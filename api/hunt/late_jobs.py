"""HuntStack searches that outlast their wait (api/integrations/splunk_jobs.py): which are still running, and what happens
to their rows when they finish.

A hunt keeps at most PER_HUNT searches running in Splunk past the wait, and all hunts together at most AT_ONCE: Splunk
caps how many searches one account runs at once, and a search left running holds a slot the next hunt needs. Past
those, a search is stopped at the wait with its rows so far. The ones kept are recorded in Redis (sid, hunt task, result
number, start) and expire on their own after a deploy or a crash; Splunk itself stops each one at CEILING.

While the hunt runs, a search that finishes replaces its rows so far before the AI's next step (adopt). Ones still
running when the hunt answers are checked every CHECK_EVERY seconds by a short task (check), which puts their full rows
into the saved hunt and marks the answer as written before they finished, so its owner can have it re-assessed.
Author: Tim Rice <tim.j.rice@hackrange.com>"""
from __future__ import annotations

import json
import logging
import time

from api.integrations.splunk_jobs import CEILING, SID, collect

log = logging.getLogger("open-ctem.hunt")
PER_HUNT = 2
AT_ONCE = 4
CHECK_EVERY = 30
MAX_ROWS = 200
_KEY = "hunt_splunk_job:"
_LOCK = "hunt_splunk_jobs_lock"


def _redis():
    import redis
    from api.core.config import get_settings
    return redis.from_url(get_settings().redis_url, decode_responses=True)


def _all(r) -> dict[str, dict]:
    out = {}
    for k in r.scan_iter(_KEY + "*", count=200):
        try:
            out[k[len(_KEY):]] = json.loads(r.get(k) or "{}")
        except (TypeError, ValueError):
            continue
    return out


def claim(task_id: str | None, sid: str) -> bool:
    """May this hunt keep this search running past the wait? Records it if so."""
    if not task_id or not SID.match(sid):
        return False
    try:
        r = _redis()
        with r.lock(_LOCK, timeout=10, blocking_timeout=5):
            kept = _all(r)
            if len(kept) >= AT_ONCE or sum(1 for v in kept.values() if v.get("task") == task_id) >= PER_HUNT:
                return False
            r.set(_KEY + sid, json.dumps({"task": task_id, "started": time.time(), "n": None}), ex=CEILING + 600)
        return True
    except Exception:   # noqa: BLE001 -- no Redis, no keeping: the search is stopped with its rows so far
        log.warning("huntstack: could not record a running search", exc_info=True)
        return False


def place(sid: str, n: int, title: str) -> None:
    """Which result of its hunt a kept search is, once the hunt has numbered it."""
    try:
        r = _redis()
        got = json.loads(r.get(_KEY + sid) or "null")
        if got:
            r.set(_KEY + sid, json.dumps({**got, "n": n, "title": title[:200]}), keepttl=True)
    except Exception:   # noqa: BLE001
        log.warning("huntstack: could not number a running search", exc_info=True)


def release(sid: str) -> None:
    try:
        _redis().delete(_KEY + sid)
    except Exception:   # noqa: BLE001 -- it expires on its own
        log.debug("huntstack: could not release a running search", exc_info=True)


def of_task(task_id: str) -> dict[str, dict]:
    try:
        return {sid: v for sid, v in _all(_redis()).items() if v.get("task") == task_id}
    except Exception:   # noqa: BLE001
        return {}


def finished(lk: dict, got: dict, secs: float, after_answer: bool) -> dict:
    """A result whose search finished after the hunt went on without it: its full rows in place of the preview."""
    from api.hunt.results import splunk_table
    cols, rows = splunk_table(got["rows"])
    out = {k: v for k, v in lk.items() if k not in ("running", "error", "rows", "more_rows")}
    out.update(columns=cols, rows=rows, count=len(rows), partial=bool(got["partial"]),
               late={"secs": int(secs), "after_answer": after_answer})
    if got["partial"] and not rows:
        out["error"] = f"Splunk stopped this search after {CEILING // 60} minutes with nothing found by then"
    return out


async def adopt(run, splunk) -> int:
    """Before the AI's next step: put the full rows of kept searches that have finished into the run. How many."""
    jobs, got_any = splunk.jobs(), 0
    for n, sid in list(run.kept.items()):
        try:
            st = await jobs.status(sid)
            if not st["done"] and time.time() - run.kept_at.get(sid, time.time()) < CEILING:
                run.results[n - 1] = {**run.results[n - 1], "running": {"progress": round(st["progress"], 2),
                                                                         "until": int(run.kept_at[sid] + CEILING)}}
                continue
            got = await collect(jobs, sid, MAX_ROWS)
        except Exception:   # noqa: BLE001 -- what it showed so far stays, marked as stopped
            log.warning("huntstack: a running search could not be read", exc_info=True)
            got = None
        run.kept.pop(n)
        release(sid)
        secs = time.time() - run.kept_at.pop(sid, time.time())
        if got is None:
            run.results[n - 1] = {**{k: v for k, v in run.results[n - 1].items() if k != "running"}, "partial": True}
            continue
        run.results[n - 1] = finished(run.results[n - 1], got, secs, after_answer=False)
        run.steps[n - 1].update(rows=run.results[n - 1]["count"], status="failed" if run.results[n - 1].get("error") else "done",
                                error=run.results[n - 1].get("error"))
        got_any += 1
    return got_any


async def check(task_id: str, owner_id: str) -> bool:
    """One look at a finished hunt's searches still running in Splunk. True while any are left to wait for."""
    from api.core.db import session_scope
    from api.hunt.engine import _enabled
    from api.integrations.base import get_connector
    kept = {sid: v for sid, v in of_task(task_id).items() if v.get("n")}
    if not kept:
        return False
    async with session_scope() as db:
        cfg = (await _enabled(db, ["splunk"], live=True) or [None])[0]
        if cfg is None:
            for sid in kept:
                release(sid)
            return False
        jobs = get_connector("splunk", cfg.config).jobs()
        done: dict[int, dict] = {}
        for sid, v in kept.items():
            age = time.time() - float(v.get("started") or 0)
            try:
                st = await jobs.status(sid)
                if not st["done"] and age < CEILING:
                    continue
                got = await collect(jobs, sid, MAX_ROWS)
            except Exception:   # noqa: BLE001
                log.warning("huntstack: a background search could not be read", exc_info=True)
                got = {"rows": [], "partial": True, "progress": 0.0}
            release(sid)
            done[int(v["n"])] = {**got, "secs": age}
        if done:
            await _into_saved(db, task_id, owner_id, done)
    return any(v.get("n") for v in of_task(task_id).values())


async def _into_saved(db, task_id: str, owner_id: str, done: dict[int, dict]) -> None:
    """The full rows into the saved hunt (saved now if its owner left the page before it finished)."""
    from datetime import datetime, timezone
    from api.hunt import saved
    from api.hunt.results import for_ui
    from api.models.incident import SavedHunt
    from sqlalchemy import select
    row = (await db.execute(select(SavedHunt).where(SavedHunt.task_id == task_id, SavedHunt.owner_id == owner_id))).scalar_one_or_none()
    if row is None:
        from api.core.tasks import celery_app
        res = celery_app.AsyncResult(task_id)
        if res.state != "SUCCESS" or not await saved.save(db, task_id, owner_id, res.result):
            return
        row = (await db.execute(select(SavedHunt).where(SavedHunt.task_id == task_id))).scalar_one()
    result = dict(row.result or {})
    lookups, trail = list(result.get("lookups") or []), [dict(t) for t in result.get("trail") or []]
    for n, got in done.items():
        if 1 <= n <= len(lookups):
            lk = finished({**lookups[n - 1], "rows": lookups[n - 1].get("rows") or []}, got, got["secs"], after_answer=True)
            lookups[n - 1] = for_ui([lk])[0]
            for t in trail:
                if t.get("n") == n:
                    t.update(rows=lk["count"], status="failed" if lk.get("error") else "done", error=lk.get("error"))
    late = dict(result.get("late") or {})
    late.update(count=int(late.get("count") or 0) + len(done), at=datetime.now(timezone.utc).isoformat())
    row.result = {**result, "lookups": lookups, "trail": trail, "late": late}
    await db.commit()
