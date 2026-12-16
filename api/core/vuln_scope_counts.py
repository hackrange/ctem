"""Per-vulnerability counts for a scoped Vulnerabilities list, built once per scope in Postgres and reused.

A scope is what narrows the list to some assets: a tag focus, a place, an asset type, or what a tag-scoped person may
see. Counting it live walks every open finding on those assets on every page load (3.8 million for a tag of about
10,000 workstations, over 30 seconds), so with a hundred people signed in it is counted once and kept:

- every page answers from the last build at once; a build older than CACHE_SECONDS or than the data (a sync marks
  the data changed) is redone in the background while the last one is still shown;
- a scope nobody has built yet is built once however many people ask; a page waits WAIT_SECONDS for it and is
  then told to ask again (202), so no request runs into the proxy's timeout;
- the key carries what the person may see (api/auth/device_scope.access_key), so a change of access is never
  answered from another scope's counts, and people with the same access share one build;
- after each sync the scopes opened in the last week are rebuilt (warm), and ones nobody opened in a week go.

A search or filter on the vulnerability itself doesn't use this: it looks up the matching vulns first and counts only
their findings live, which is quick (api/routes/vuln_list_query._matching_ids)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, distinct, func, insert, literal, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.device_scope_exempt import in_scope
from api.models.device import Device
from api.models.vuln import Finding, FindingStatus
from api.models.vuln_scope import VulnScopeBuild, VulnScopeCount

log = logging.getLogger("open-ctem.vuln_scope_counts")

CACHE_SECONDS = 900   # a build older than this is redone in the background while it is still shown
WAIT_SECONDS = 15     # how long a page waits for a first build before it is told to ask again
KEEP_DAYS = 7         # a scope nobody opened for this long is dropped
USED_EVERY = 300      # how often a scope's last-opened time is written (not on every page)
_OPEN = (FindingStatus.open, FindingStatus.in_progress)
ENABLED = True        # tests turn it off where they check live counts right after changing data
_AT_ONCE = 2          # builds one app process runs at the same time; each is a heavy query
_slots: asyncio.Semaphore | None = None
_BUILDS: set = set()  # background builds, kept referenced until done


def key_of(access: str, tags: list[str] | None, where: dict | None, device_type: str | None) -> str:
    """The scope's key: what the viewer may see, and the tag, place and asset type picked."""
    recipe = [access, sorted(t for t in (tags or []) if t), {k: v for k, v in sorted((where or {}).items()) if v},
              device_type or ""]
    return hashlib.sha256(json.dumps(recipe, sort_keys=True).encode()).hexdigest()[:40]


def _grades(dialect: str):
    if dialect == "postgresql":
        return func.string_agg(distinct(Finding.risk_grade), "")
    return func.group_concat(distinct(Finding.risk_grade))   # SQLite (tests): "A,B"; read with contains()


async def build(db: AsyncSession, key: str, scope, recipe: dict) -> int:
    """Count the scope now and replace its saved counts in one transaction (readers see the old ones until then)."""
    dialect = (await db.connection()).dialect.name
    if dialect == "postgresql":
        from sqlalchemy import text
        await db.execute(text("SET LOCAL work_mem = '256MB'"))   # sort the scope's findings in memory, once per build
    counted = (select(literal(key), Finding.vuln_id, func.count(distinct(Finding.device_id)), func.min(Finding.first_detected),
                      _grades(dialect))
               .join(Device, Device.id == Finding.device_id)
               .where(Finding.status.in_(_OPEN), in_scope(), scope)
               .group_by(Finding.vuln_id))
    await db.execute(delete(VulnScopeCount).where(VulnScopeCount.scope_key == key))
    await db.execute(insert(VulnScopeCount).from_select(["scope_key", "vuln_id", "n", "oldest", "grades"], counted))
    rows = (await db.execute(select(func.count()).select_from(VulnScopeCount).where(VulnScopeCount.scope_key == key))).scalar_one()
    now = datetime.now(timezone.utc)
    got = await db.get(VulnScopeBuild, key)
    if got is None:
        db.add(VulnScopeBuild(scope_key=key, built_at=now, used_at=now, rows=rows, recipe=recipe))
    else:
        got.built_at, got.rows, got.recipe = now, rows, recipe
    await db.commit()
    return rows


async def _dirty_at() -> float | None:
    """When a sync last changed the data (the dashboards' mark), or None."""
    import redis.asyncio as aioredis

    from api.core import vuln_dashboard as vd
    from api.core.config import get_settings
    r = aioredis.from_url(get_settings().redis_url)
    try:
        v = await r.get(vd.DIRTY_KEY)
        return float(v) if v else None
    except Exception:  # noqa: BLE001 -- without Redis, the age alone decides
        return None
    finally:
        await r.aclose()


async def _lock(key: str) -> bool:
    """One build per scope across every app process (Redis); True when this caller should build it."""
    import redis.asyncio as aioredis

    from api.core.config import get_settings
    r = aioredis.from_url(get_settings().redis_url)
    try:
        return bool(await r.set(f"vulnscope:building:{key}", "1", nx=True, ex=600))
    except Exception:  # noqa: BLE001 -- no Redis: build anyway, at worst twice
        return True
    finally:
        await r.aclose()


async def _unlock(key: str) -> None:
    import redis.asyncio as aioredis

    from api.core.config import get_settings
    r = aioredis.from_url(get_settings().redis_url)
    try:
        await r.delete(f"vulnscope:building:{key}")
    except Exception:  # noqa: BLE001 -- the lock runs out by itself
        log.warning("vulnerability count lock not released; it expires on its own")
    finally:
        await r.aclose()


def _session():
    from api.core.db import session_scope
    return session_scope()


async def mark_stale(db: AsyncSession) -> None:
    """A finding's status changed here (not by a sync): every saved scope is redone on its next visit."""
    await db.execute(update(VulnScopeBuild).values(built_at=datetime(2000, 1, 1, tzinfo=timezone.utc)))


def _in_background(key: str, scope, recipe: dict) -> None:
    async def run():
        global _slots
        _slots = _slots or asyncio.Semaphore(_AT_ONCE)
        try:
            async with _slots:
                async with _session() as db:
                    await build(db, key, scope, recipe)
        except Exception:  # noqa: BLE001 -- logged; the next visit tries again
            log.exception("vulnerability counts for a scope not built")
        finally:
            await _unlock(key)
    task = asyncio.get_running_loop().create_task(run())
    _BUILDS.add(task)
    task.add_done_callback(_BUILDS.discard)


async def ready(db: AsyncSession, key: str, scope, recipe: dict, wait: float | None = None) -> bool:
    """True when saved counts for this scope can be read now (perhaps a little old, with a rebuild under way);
    False when the first build isn't done within `wait` (the page asks again)."""
    got = (await db.execute(select(VulnScopeBuild.built_at, VulnScopeBuild.used_at).where(VulnScopeBuild.scope_key == key))).first()
    now = datetime.now(timezone.utc)
    if got is not None:
        built, used = (_aware(got[0]), _aware(got[1]))
        dirty = await _dirty_at()
        if ((dirty and built.timestamp() < dirty) or (now - built).total_seconds() > CACHE_SECONDS) and await _lock(key):
            _in_background(key, scope, recipe)
        if used is None or (now - used).total_seconds() > USED_EVERY:
            await db.execute(update(VulnScopeBuild).where(VulnScopeBuild.scope_key == key).values(used_at=now))
            await db.commit()
        return True
    if await _lock(key):
        _in_background(key, scope, recipe)
    end = time.monotonic() + (WAIT_SECONDS if wait is None else wait)
    while time.monotonic() < end:
        await asyncio.sleep(0.5)
        if (await db.execute(select(VulnScopeBuild.scope_key).where(VulnScopeBuild.scope_key == key))).first():
            return True
    return False


def _aware(dt):
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def counts(key: str, grade: str | None = None):
    """The saved counts as the list's scoped_counts (vuln_id, n, oldest, has_grade)."""
    from sqlalchemy import case
    has_grade = case((VulnScopeCount.grades.contains(grade), 1), else_=0) if grade else literal(1)
    return (select(VulnScopeCount.vuln_id.label("vuln_id"), VulnScopeCount.n.label("n"), VulnScopeCount.oldest.label("oldest"),
                   has_grade.label("has_grade"))
            .where(VulnScopeCount.scope_key == key)
            .subquery("scoped_counts"))


async def warm(db: AsyncSession) -> int:
    """After a sync (and every 15 minutes): rebuild the scopes opened in the last week, drop the rest."""
    from api.auth.device_scope import access_key, device_scope
    from api.core import owner_filters
    from api.models.user import User
    from api.routes import device_query as dq
    from sqlalchemy.orm import selectinload
    cut = datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)
    old = (await db.execute(select(VulnScopeBuild.scope_key).where(VulnScopeBuild.used_at < cut))).scalars().all()
    for k in old:
        await db.execute(delete(VulnScopeCount).where(VulnScopeCount.scope_key == k))
        await db.execute(delete(VulnScopeBuild).where(VulnScopeBuild.scope_key == k))
    await db.commit()
    dirty = await _dirty_at()
    done = 0
    for k, built, recipe in (await db.execute(select(VulnScopeBuild.scope_key, VulnScopeBuild.built_at, VulnScopeBuild.recipe))).all():
        if not ((dirty and _aware(built).timestamp() < dirty) or (datetime.now(timezone.utc) - _aware(built)).total_seconds() > CACHE_SECONDS):
            continue
        try:
            scope, access = None, "all"
            if recipe.get("viewer"):
                u = (await db.execute(select(User).options(selectinload(User.roles)).where(User.id == recipe["viewer"]))).scalar_one_or_none()
                if u is None or not u.is_active:
                    continue
                scope, access = await device_scope(u, db), await access_key(u, db)
            scope = owner_filters.typed(dq.with_location(dq.with_tags(scope, recipe.get("tags")), recipe.get("where") or {}),
                                        recipe.get("device_type"))
            if scope is None or key_of(access, recipe.get("tags"), recipe.get("where"), recipe.get("device_type")) != k:
                continue   # their access changed: that scope is no longer theirs; it ages out
            if await _lock(k):
                try:
                    await build(db, k, scope, recipe)
                    done += 1
                finally:
                    await _unlock(k)
        except Exception:  # noqa: BLE001 -- one scope failing doesn't stop the rest
            await db.rollback()
            log.exception("vulnerability counts for a scope not warmed")
    return done


async def for_list(db: AsyncSession, user, base, tags, where: dict | None, device_type: str | None, scope,
                   wait: float | None = None) -> tuple[str | None, bool]:
    """(key, ready) for a scoped list without a narrowing search. base: the viewer's own device scope (None when they
    see everything). key None: count live (a scope this can't key safely)."""
    from api.auth.device_scope import access_key
    if not ENABLED:
        return None, True
    access = "all" if base is None else await access_key(user, db)
    if base is not None and access == "all":
        return None, True   # limited some other way than tags and assignments: never shared, so counted live
    tags = [t for t in (tags or []) if t][:10]
    where = {k: v for k, v in (where or {}).items() if v}
    key = key_of(access, tags, where, device_type)
    recipe = {"viewer": str(user.id) if base is not None else None, "tags": tags, "where": where, "device_type": device_type}
    return key, await ready(db, key, scope, recipe, wait)
