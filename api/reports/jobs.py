"""Deck generation as a background job: a deck can take longer than the reverse proxy waits for one request.

A job belongs to the person who started it (its id is random, and anyone else gets the same "not found" as for an
id that doesn't exist). Its state and the finished file are kept in Redis for TTL seconds, so any app process can
answer; without Redis, in this process only. One running job per person, and RUNNING per app process."""
from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time

log = logging.getLogger("open-ctem.reports")
TTL = 900
LIMIT = 600            # seconds one deck may take
RUNNING = 2
_sem = asyncio.Semaphore(RUNNING)
_local: dict[str, tuple[float, dict, bytes | None]] = {}
_tasks: set = set()


def _redis():
    try:
        import redis.asyncio as aioredis

        from api.core.config import get_settings
        return aioredis.from_url(get_settings().redis_url, socket_connect_timeout=1, socket_timeout=3)
    except Exception:   # noqa: BLE001
        return None


async def _put(job: str, state: dict, blob: bytes | None = None) -> None:
    _local[job] = (time.monotonic(), state, blob if blob is not None else (_local.get(job) or (0, {}, None))[2])
    for k in [k for k, v in _local.items() if time.monotonic() - v[0] > TTL]:
        _local.pop(k, None)
    r = _redis()
    if r is None:
        return
    try:
        await r.set(f"pptjob:{job}", json.dumps(state), ex=TTL)
        if blob is not None:
            await r.set(f"pptjob:{job}:file", blob, ex=TTL)
    except Exception:   # noqa: BLE001 - this process's copy still answers
        log.warning("PowerPoint job %s: Redis write failed; kept in this process", job)
    finally:
        await r.aclose()


async def get(job: str, owner: str, with_file: bool = False) -> tuple[dict | None, bytes | None]:
    """The job's state (and file) if this person started it; (None, None) otherwise."""
    state, blob = None, None
    r = _redis()
    if r is not None:
        try:
            raw = await r.get(f"pptjob:{job}")
            state = json.loads(raw) if raw else None
            if state is not None and with_file:
                blob = await r.get(f"pptjob:{job}:file")
        except Exception:   # noqa: BLE001
            state = None
        finally:
            await r.aclose()
    if state is None and job in _local:
        _, state, blob = _local[job]
    if state is None or state.get("owner") != owner:
        return None, None
    return state, blob


async def _claim(owner: str) -> bool:
    """One running deck per person: False when theirs is still running."""
    r = _redis()
    if r is None:
        return not any(v[1].get("owner") == owner and v[1].get("state") == "running" for v in _local.values())
    try:
        return bool(await r.set(f"pptuser:{owner}", "1", nx=True, ex=LIMIT + 60))
    except Exception:   # noqa: BLE001
        return True
    finally:
        await r.aclose()


async def _release(owner: str) -> None:
    r = _redis()
    if r is None:
        return
    try:
        await r.delete(f"pptuser:{owner}")
    except Exception:   # noqa: BLE001 - the lock runs out by itself
        log.warning("PowerPoint job lock: Redis delete failed; it expires on its own")
    finally:
        await r.aclose()


async def start(owner: str, name: str, work) -> str | None:
    """Starts work(progress) -> bytes in the background; the job id, or None when this person has one running
    or this process is at its limit."""
    if _sem.locked() or not await _claim(owner):
        return None
    job = secrets.token_urlsafe(24)
    state = {"owner": owner, "state": "running", "done": 0, "total": 0, "name": name, "started": time.time()}
    await _put(job, state)

    async def progress(done: int, total: int) -> None:
        state.update(done=done, total=total)
        await _put(job, state)

    async def run() -> None:
        async with _sem:
            try:
                blob = await asyncio.wait_for(work(progress), LIMIT)
                state.update(state="done", size=len(blob))
                await _put(job, state, blob)
            except asyncio.TimeoutError:
                state.update(state="error", error="The deck took too long to build. Try a shorter range or fewer slides.")
                await _put(job, state)
            except Exception:   # noqa: BLE001 - the details go to the log, never to the page
                ref = secrets.token_hex(4)
                log.exception("PowerPoint deck failed (ref %s)", ref)
                state.update(state="error", error=f"The deck couldn't be built (reference {ref}). Try again; if it keeps "
                                                   "failing, ask an admin to check the template.")
                await _put(job, state)
            finally:
                await _release(owner)
    t = asyncio.create_task(run())
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    return job
