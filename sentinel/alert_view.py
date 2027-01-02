"""Numbers from Sentinel Alert for the phone application: a fixed list of read-only views, asked with the service token.

One answer serves everybody for a while and one request at a time asks for each view; whoever comes meanwhile gets the
last answer or "busy" and does not wait. An Alert that does not answer is left alone for a moment. Nothing is asked under a lock.

The trap in detail (PARAMS) has parameters from a fixed list. They may take Alert longer, or an older Alert may not know
them: such a failure pauses only that view, never the others.
"""
import ipaddress
import json
import logging
import re
import threading
import time
from urllib.parse import urlencode

from . import aegis_block, outbound

logger = logging.getLogger(__name__)

VIEWS = {"summary": 30, "stream": 15, "countries": 60, "asn": 60, "trends": 60, "honeypot": 30, "devices": 30,
         "trap": 60, "trap-service": 60, "trap-commands": 60, "trap-command": 60, "trap-game": 60, "trap-player": 60,
         "traps-overview": 60, "traps-sources": 60, "traps-source": 30,
         "places": 300, "services": 30}     # seconds kept
_DAYS, _SERVICE, _PAGE = r"1|7|30|90", r"[a-z][a-z0-9-]{0,19}", r"[1-9][0-9]{0,3}"
_IP = r"[0-9a-f.:]{2,45}"
PARAMS = {"trap": {"days": _DAYS},                                                     # view -> parameter -> its whole form
          "trap-service": {"days": _DAYS, "service": _SERVICE},
          "trap-commands": {"days": _DAYS, "service": _SERVICE, "page": _PAGE},
          "trap-command": {"days": _DAYS, "service": _SERVICE, "page": _PAGE, "id": r"[0-9a-f]{16}"},
          "trap-game": {"days": _DAYS, "page": _PAGE},
          "trap-player": {"days": _DAYS, "page": _PAGE, "ip": _IP},
          # the traps in detail of the web interface; "raw" is not here: only the server adds it (routes/alert_app.py)
          "traps-overview": {"days": _DAYS, "trap": _SERVICE},
          "traps-sources": {"days": _DAYS, "trap": _SERVICE, "page": _PAGE, "all": "1"},
          "traps-source": {"days": _DAYS, "page": _PAGE, "ip": _IP}}
_NEEDED = {"service", "id", "ip"}
LONG_S = 300                 # a month or three of the trap cost Alert seconds and change slowly: kept longer
MAX_KEPT = 40                # answers to different parameters, all views together
DEADLINE_S = 5
TRAP_DEADLINE_S = 12         # the application waits 15 s
PAUSE_S = {"unreachable": 15, "old_alert": 60}
BUSY_S = 2
STALE_S = 120                # while somebody asks, an answer up to this old is still given
MAX_ANSWER = 1024 * 1024

_lock = threading.Lock()
_kept = {}                   # name and parameters -> (monotonic time, body)
_asking = set()
_down = {"code": "", "until": 0.0}
_paused = {}                 # view with parameters -> the same as _down


class Unavailable(Exception):
    """`code`: "unreachable", "old_alert" or "busy"; `retry` = seconds to wait."""

    def __init__(self, code, retry):
        super().__init__(code)
        self.code, self.retry = code, max(1, int(retry + 0.99))


def question(name: str, args):
    """The parameters of the request as a query in one fixed order; None when one is unknown, repeated, missing or not of its
    form. The views without parameters ignore them."""
    forms = PARAMS.get(name)
    if forms is None:
        return ""
    given = [(k, v) for k, v in args.items(multi=True) if k != "lang"]      # the application adds it to every question
    if name.startswith("traps-"):
        given = [(k, v) for k, v in given if k != "trap" or v]               # "all traps" is an empty one
    values = dict(given)
    if len(values) != len(given) or not set(values) <= set(forms) or not _NEEDED & set(forms) <= set(values):
        return None
    if not all(re.fullmatch(forms[k], v) for k, v in values.items()):
        return None
    try:
        ipaddress.ip_address(values.get("ip", "192.0.2.1"))
    except ValueError:
        return None
    return urlencode(sorted(values.items()))


def _keep(name, query) -> int:
    return LONG_S if "days=30" in query or "days=90" in query else VIEWS[name]


def get(name: str, query: str = "") -> bytes:
    """The JSON for the phone. `name` must be one of VIEWS, `query` comes from question()."""
    now, key = time.monotonic(), name + "?" + query if query else name
    with _lock:
        at, body = _kept.get(key, (0.0, None))
        if body and now - at < _keep(name, query):
            return body
        for down in (_down, _paused.get(name)):
            if down and now < down["until"]:
                raise Unavailable(down["code"], down["until"] - now)
        if name in _asking:
            if body and now - at < STALE_S:
                return body
            raise Unavailable("busy", BUSY_S)
        _asking.add(name)
    code = ""
    try:
        data = _ask(key, TRAP_DEADLINE_S if name in PARAMS else DEADLINE_S)
        body = json.dumps({"name": name, "at": int(time.time()), "max_age": _keep(name, query), "data": data}, separators=(",", ":")).encode()
    except LookupError:
        code = "old_alert"
    except Exception as e:                    # noqa: BLE001 - any failure means the same for the phone
        code = "unreachable"
        logger.warning("Alert did not give '%s' for the application: %s", name, e if isinstance(e, ValueError) else type(e).__name__)
    finally:
        with _lock:
            _asking.discard(name)
            if code:
                # "it does not know this view" says nothing about the others; no answer pauses all of them
                (_paused.setdefault(name, {}) if name in PARAMS or code == "old_alert" else _down).update(code=code, until=time.monotonic() + PAUSE_S[code])
            elif body:
                _kept.pop(key, None)                  # the oldest answer stays the first
                _kept[key] = (time.monotonic(), body)
                while len(_kept) > MAX_KEPT:
                    del _kept[next(iter(_kept))]
    if code:
        raise Unavailable(code, PAUSE_S[code])
    return body


def _ask(path: str, limit: float) -> dict:
    with outbound.Deadline(limit, here=True) as deadline, outbound.session() as session:      # the address is from config.yaml
        verify = aegis_block._verify()
        if verify is not True:
            session.verify = verify
        with session.get(aegis_block._alert_url() + "/api/phone/" + path, headers=aegis_block._headers(), timeout=limit,
                         allow_redirects=False, stream=True) as r:
            if r.status_code == 404:
                raise LookupError(path)
            if r.status_code != 200:
                raise ValueError("HTTP %d" % r.status_code)
            raw = r.raw.read(MAX_ANSWER + 1, decode_content=True)
        if deadline.over:
            raise ValueError("too slow")
    if len(raw) > MAX_ANSWER:
        raise ValueError("the answer is too long")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("unexpected answer")
    return data
