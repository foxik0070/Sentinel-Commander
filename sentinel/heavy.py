"""Overviews that go through a large part of the database: computed once and shared for a while, one at a time.

Anyone signed in may open them, and one takes 5 to 15 seconds of a processor; without this ten open pages stop the server.
"""
import threading
import time

from . import scope_policy, state_base

_MAX = 32
_kept = {}                      # key -> (when, value)
_locks = {}
_guard = threading.Lock()
_one = threading.Lock()         # different overviews do not run side by side either


def _viewer():
    """What the caller may see is a part of the key: nobody gets the numbers computed for somebody with more rights."""
    a = scope_policy.current()
    seen = None if a is None else (repr(a.perms and sorted(a.perms)), repr(a.scope), repr(a.also))
    return seen, scope_policy.root_hidden()


def once(name, seconds, compute, *key):
    """compute(), or what it returned to somebody with the same rights less than `seconds` ago. Do not change the result."""
    key = (state_base._db_file(), name, key, _viewer())
    with _guard:
        lock = _locks.setdefault(key, threading.Lock())
    with lock:                                          # the others wait for the first one instead of computing the same
        at, value = _kept.get(key, (0, None))
        if at and time.monotonic() - at < seconds:
            return value
        with _one:
            value = compute()
        with _guard:
            if len(_kept) >= _MAX:
                for old in sorted(_kept, key=lambda k: _kept[k][0])[:_MAX // 2]:
                    del _kept[old]
                    _locks.pop(old, None)
            _kept[key] = (time.monotonic(), value)
        return value
