"""How many jobs each worker runs at once (Admin > Utilization > Background workers), applied live.

Two workers: "background" runs syncs, rescores and scheduled jobs; "interactive" runs what a person clicked and is
waiting on (task_routes in api/core/tasks.py). docker-compose.yml starts each with 4 slots; when a worker starts and
whenever an admin saves, each is grown or shrunk to the saved count through Celery's remote control, no restart.
Remote control runs only inside a worker (api/core/tasks_workers.py): a broadcast waiting on replies holds the
Python lock long enough that a web process stops answering its supervisor and is restarted."""
from __future__ import annotations

import json
import logging

from sqlalchemy import select

log = logging.getLogger("open-ctem.workers")

KEY = "workers.slots"
KINDS = ("background", "interactive")
DEFAULTS = {"background": 4, "interactive": 4}
LOW, HIGH = 1, 16
QUEUE = {"background": "celery", "interactive": "interactive"}
TIMEOUT = 2.0   # seconds to wait for workers to answer


def kind_of(node: str) -> str:
    return "interactive" if node.startswith("interactive@") else "background"


def clean(raw) -> dict:
    """The saved counts, each a whole number inside the limits; anything else is the default."""
    out = dict(DEFAULTS)
    if isinstance(raw, dict):
        for k in KINDS:
            v = raw.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and LOW <= v <= HIGH:
                out[k] = v
    return out


async def load(db) -> dict:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting.value).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        return clean(json.loads(row) if row else None)
    except ValueError:
        return dict(DEFAULTS)


def _sizes(app, nodes: list[str] | None = None) -> dict[str, int]:
    stats = app.control.inspect(timeout=TIMEOUT, destination=nodes).stats() or {}
    # The live process count: a pool grown or shrunk by remote control keeps its starting max-concurrency figure
    return {n: len((s.get("pool") or {}).get("processes") or []) or int((s.get("pool") or {}).get("max-concurrency") or 0)
            for n, s in stats.items()}


def apply(app, slots: dict, nodes: list[str] | None = None) -> dict[str, str]:
    """Grow or shrink each answering worker (or only `nodes`) to its kind's count. A pool can't shrink while every
    process is busy: that worker keeps its size and the next start or save tries again."""
    done = {}
    for node, size in _sizes(app, nodes).items():
        want = slots[kind_of(node)]
        if not size or size == want:
            done[node] = "unchanged"
            continue
        call = app.control.pool_grow if want > size else app.control.pool_shrink
        reply = call(abs(want - size), destination=[node], reply=True, timeout=TIMEOUT) or []
        ok = any("ok" in (r.get(node) or {}) for r in reply)
        done[node] = f"{size}->{want}" if ok else f"{size}, could not change now"
        log.info("worker %s slots %s", node, done[node])
    return done


def status(app, redis_url: str, slots: dict) -> dict:
    """Each worker's slots, what it is running and holding, and how many jobs wait in each queue."""
    import redis
    i = app.control.inspect(timeout=TIMEOUT)
    sizes = _sizes(app)
    active, reserved = i.active() or {}, i.reserved() or {}
    r = redis.from_url(redis_url)
    try:
        queued = {k: int(r.llen(QUEUE[k])) for k in KINDS}
    finally:
        r.close()
    workers = [{"kind": kind_of(n), "slots": sizes[n], "running": len(active.get(n) or []),
                "holding": len(reserved.get(n) or [])} for n in sorted(sizes)]
    return {"slots": slots, "defaults": DEFAULTS, "low": LOW, "high": HIGH, "queued": queued, "workers": workers,
            "missing": [k for k in KINDS if not any(w["kind"] == k for w in workers)]}
