"""Signs of life of the main loops. The systemd watchdog is fed only while they turn (__main__): a thread that feeds it
whatever happens would keep a server alive that no longer does its work."""
import time

LIMIT_S = 1800                                 # the hourly work (backup, checks of the databases) may take minutes on a slow card
_beats: dict = {}


def beat(name: str) -> None:
    _beats[name] = time.monotonic()


def stopped() -> str:
    """Names of the loops that have not turned for LIMIT_S, '' when all do. One that has not started yet does not count."""
    now = time.monotonic()
    return ", ".join(n for n, at in sorted(_beats.items()) if now - at > LIMIT_S)


# The loops that collect and watch, for /healthz: name -> (last turn, seconds it may stay away). Kept apart from the
# beats above: a late one here is reported to a watcher outside, it does not make systemd restart the service.
_loops: dict = {}


def tick(name: str, limit: int) -> None:
    _loops[name] = (time.monotonic(), limit)


def late() -> str:
    now = time.monotonic()
    return ", ".join(n for n, (at, limit) in sorted(_loops.items()) if now - at > limit)
