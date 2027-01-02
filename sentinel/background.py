"""Small bounded pools for work that is started once per event (a notification, an auto-remediation, an issue sync).

A thread per event is fine until a burst arrives (a mass outage, a hundred tickets at once): then hundreds of threads
wait on the network at the same time. Here each kind of work has a fixed number of daemon workers and a bounded queue;
a task that does not fit is refused (and logged) instead of growing without limit. Only submit_urgent goes past the limit:
whoever calls it bounds how many there are. Daemon threads on purpose: a stuck network call must not hold up the shutdown
of the service.
"""
import collections
import itertools
import logging
import queue
import threading

logger = logging.getLogger(__name__)

LIMITS = {"notify": 4, "notify_app": 1, "notify_out": 4, "remediate": 2, "sync": 2, "aegis": 3}   # workers per kind
DEFAULT_LIMIT = 2
QUEUE_MAX = 200

TURN_MAX = 50                                 # waiting tasks of one name

_lock = threading.RLock()
_queues = {}
_order = itertools.count()
_turns = {}                                   # (kind, name): tasks that go one after another


def _worker(kind, q):
    while True:
        _, _, fn, args, kwargs = q.get()
        try:
            fn(*args, **kwargs)
        except Exception:
            logger.exception("background task '%s' failed", kind)


def submit(kind, fn, *args, **kwargs):
    """Run fn(*args, **kwargs) in the pool of this kind. True = accepted, False = the queue is full (dropped)."""
    q = _queue(kind)
    if q.qsize() >= QUEUE_MAX:
        logger.warning("background queue '%s' is full, a task was dropped", kind)
        return False
    q.put((1, next(_order), fn, args, kwargs))
    return True


def submit_urgent(kind, fn, *args, **kwargs):
    """Like submit, for the message about a critical finding: goes before the others and is never refused."""
    _queue(kind).put((0, next(_order), fn, args, kwargs))


def _queue(kind):
    with _lock:
        q = _queues.get(kind)
        if q is None:
            q = _queues[kind] = queue.PriorityQueue()
            for i in range(LIMITS.get(kind, DEFAULT_LIMIT)):
                threading.Thread(target=_worker, args=(kind, q), daemon=True, name="bg-%s-%d" % (kind, i)).start()
    return q


def submit_in_turn(kind, name, fn, *args):
    """Like submit, but tasks of one name never run at the same time and take turns with other names, so that a slow
    receiver holds one worker at most. False = refused."""
    with _lock:
        waiting = _turns.get((kind, name))
        if waiting is not None:
            if len(waiting) >= TURN_MAX:
                return False
            waiting.append((fn, args))
            return True
        _turns[(kind, name)] = collections.deque([(fn, args)])
        if submit(kind, _next, kind, name):
            return True
        del _turns[(kind, name)]
        return False


def _next(kind, name):
    while True:
        fn, args = _turns[(kind, name)][0]
        try:
            fn(*args)
        except Exception:
            logger.exception("background task '%s' failed", kind)
        with _lock:
            waiting = _turns[(kind, name)]
            waiting.popleft()
            if not waiting:
                del _turns[(kind, name)]
                return
            if submit(kind, _next, kind, name):
                return


def in_turn(kind) -> set:
    """Names with a task that waits or runs."""
    with _lock:
        return {name for k, name in _turns if k == kind}


def lengths() -> dict:
    """Tasks waiting in each queue that has been used."""
    with _lock:
        return {kind: q.qsize() for kind, q in _queues.items()}
