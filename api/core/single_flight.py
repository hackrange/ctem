"""One run at a time for a worker job, across processes: a Redis lock with a random token, released only by its holder
(compare and delete), else a process lock when there is no Redis. A caller that finds the lock held can ask the holder
to go round once more (rerun), so a change made mid-run is never lost to a run that read the old state."""
from __future__ import annotations

import logging
import secrets
import threading

log = logging.getLogger("open-ctem.single_flight")
_LOCAL: dict[str, threading.Lock] = {}
_LOCAL_GUARD = threading.Lock()
_RERUN: set[str] = set()   # without Redis: only this process
_RELEASE = "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end return 0"
_EXTEND = "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('EXPIRE', KEYS[1], ARGV[2]) end return 0"


def _client():
    from api.core.pipeline_gate import client
    return client()


def _local(name: str) -> threading.Lock:
    with _LOCAL_GUARD:
        return _LOCAL.setdefault(name, threading.Lock())


def acquire(name: str, ttl: int):
    """A handle when this run may go ahead, None when another run holds the lock."""
    r = _client()
    if r is None:
        return ("local", name, None) if _local(name).acquire(blocking=False) else None
    token = secrets.token_hex(8)
    return ("redis", name, (r, token)) if r.set(name, token, nx=True, ex=ttl) else None


def extend(held, ttl: int) -> None:
    """Push the lock's expiry out again (long runs call this as they go)."""
    kind, name, data = held
    if kind != "redis":
        return
    r, token = data
    try:
        r.eval(_EXTEND, 1, name, token, ttl)
    except Exception:  # noqa: BLE001 -- the lock still holds until its last expiry
        log.warning("couldn't extend the %s lock", name)


def release(held) -> None:
    kind, name, data = held
    if kind == "local":
        _local(name).release()
        return
    r, token = data
    try:
        r.eval(_RELEASE, 1, name, token)
    except Exception:  # noqa: BLE001 -- the lock runs out on its own
        log.warning("couldn't release the %s lock; it expires by itself", name)


def request_rerun(name: str, ttl: int) -> None:
    """Ask whoever runs next (or is running now) to read the state again. Harmless when nobody is running."""
    r = _client()
    if r is None:
        _RERUN.add(name)
        return
    r.set(name + ":rerun", "1", ex=ttl)


def take_rerun(name: str) -> bool:
    """True once for each rerun request, clearing it."""
    r = _client()
    if r is None:
        if name in _RERUN:
            _RERUN.discard(name)
            return True
        return False
    return bool(r.delete(name + ":rerun"))
