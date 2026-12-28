"""Numbers from Sentinel Alert for the phone application: a fixed list of read-only views, asked with the service token.

One answer serves everybody for a while and one request at a time asks for each view; whoever comes meanwhile gets the
last answer or "busy" and does not wait. An Alert that does not answer is left alone for a moment. Nothing is asked under a lock.
"""
import json
import logging
import threading
import time

from . import aegis_block, outbound

logger = logging.getLogger(__name__)

VIEWS = {"summary": 30, "stream": 15, "countries": 60, "asn": 60, "trends": 60, "honeypot": 30, "devices": 30}   # seconds kept
DEADLINE_S = 5
PAUSE_S = {"unreachable": 15, "old_alert": 60}
BUSY_S = 2
STALE_S = 120                # while somebody asks, an answer up to this old is still given
MAX_ANSWER = 1024 * 1024

_lock = threading.Lock()
_kept = {}                   # name -> (monotonic time, body)
_asking = set()
_down = {"code": "", "until": 0.0}


class Unavailable(Exception):
    """`code`: "unreachable", "old_alert" or "busy"; `retry` = seconds to wait."""

    def __init__(self, code, retry):
        super().__init__(code)
        self.code, self.retry = code, max(1, int(retry + 0.99))


def get(name: str) -> bytes:
    """The JSON for the phone. `name` must be one of VIEWS."""
    now = time.monotonic()
    with _lock:
        at, body = _kept.get(name, (0.0, None))
        if body and now - at < VIEWS[name]:
            return body
        if now < _down["until"]:
            raise Unavailable(_down["code"], _down["until"] - now)
        if name in _asking:
            if body and now - at < STALE_S:
                return body
            raise Unavailable("busy", BUSY_S)
        _asking.add(name)
    code = ""
    try:
        data = _ask(name)
        body = json.dumps({"name": name, "at": int(time.time()), "max_age": VIEWS[name], "data": data}, separators=(",", ":")).encode()
    except LookupError:
        code = "old_alert"
    except Exception as e:                    # noqa: BLE001 - any failure means the same for the phone
        code = "unreachable"
        logger.warning("Alert did not give '%s' for the application: %s", name, e if isinstance(e, ValueError) else type(e).__name__)
    finally:
        with _lock:
            _asking.discard(name)
            if code:
                _down.update(code=code, until=time.monotonic() + PAUSE_S[code])
            elif body:
                _kept[name] = (time.monotonic(), body)
    if code:
        raise Unavailable(code, PAUSE_S[code])
    return body


def _ask(name: str) -> dict:
    with outbound.Deadline(DEADLINE_S, here=True) as deadline, outbound.session() as session:      # the address is from config.yaml
        verify = aegis_block._verify()
        if verify is not True:
            session.verify = verify
        with session.get(aegis_block._alert_url() + "/api/phone/" + name, headers=aegis_block._headers(), timeout=DEADLINE_S,
                         allow_redirects=False, stream=True) as r:
            if r.status_code == 404:
                raise LookupError(name)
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
