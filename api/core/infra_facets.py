"""The Priority Calculator's Infrastructure facet snapshot. Counting the live estate (millions of findings) takes
seconds, so the worker folds it into one row per vulnerability and the facet options it falls under, labeled by the
matching list's own conditions (api/core/priority_facets.py), and the facet counts read that instead.

- Only for viewers who see every asset: a scoped viewer always gets the live count, so a snapshot never counts
  assets they can't see.
- Refreshed at the end of each post-sync pipeline and every 10 minutes (api/core/tasks_priority.py), one run at a
  time (a Redis lock, else a process lock), so overlapping runs never stack.
- Atomic: a new generation is written in full (one INSERT ... SELECT, which only reads findings and takes no lock
  that blocks their writers), then one short transaction points readers at it and drops all but it and the one
  before it, so a reader that has just read the old pointer still counts from rows that exist.
- Counts are as of the snapshot ("as_of"); the matching list stays live and is the source of truth."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from sqlalchemy import String, case, cast, delete, false, func, insert, literal, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import single_flight
from api.models.device import Device
from api.models.priority import InfraFacetRow as IFR
from api.scoring import priority_matrix as pm

log = logging.getLogger("open-ctem.infra_facets")
KEY = "infra_facets_snapshot"
LOCK = "priority:infra-facets"
# longer than any one run can take: the build has a statement timeout below this, and the scheduled task's own time
# limit is shorter still, so a second run never starts while the first is writing
LOCK_TTL = 1800
BUILD_TIMEOUT_S = 1500


async def current(db: AsyncSession) -> dict | None:
    """{"generation", "as_of"} of the snapshot readers use, or None before the first run."""
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting.value).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        got = json.loads(row) if row else None
    except ValueError:
        return None
    if not isinstance(got, dict) or not isinstance(got.get("generation"), int) or not isinstance(got.get("as_of"), str):
        return None
    return {"generation": got["generation"], "as_of": got["as_of"]}


def rows(generation: int, asset_type: str | None = None):
    """The snapshot's rows in the shape priority_facets counts (one criticality flag per option), narrowed to an
    Infrastructure asset type the same way the list narrows it (virtual desktops apart when Tag mapping marks them)."""
    conds = [IFR.generation == generation]
    if asset_type == "virtual_desktop":
        conds.append(IFR.vdi.is_(True))
    elif asset_type:
        conds.append(IFR.device_type == asset_type)
        if asset_type in ("workstation", "server"):
            conds.append(IFR.vdi.is_(False))
    flags = [case((IFR.criticality == o, 1), else_=0).label("c_" + o) for o in pm.CRITICALITY]
    return select(IFR.vuln_id, IFR.exploitation, IFR.exposure, IFR.automatable, IFR.impact, *flags).where(*conds).subquery("r")


async def _build(db: AsyncSession, generation: int):
    """INSERT ... SELECT of one generation: the live facet rows (the list's conditions) plus the asset type."""
    from api.core import priority_facets as pf
    from api.core import priority_matches as pmx
    from api.core import priority_signals as signals
    from api.core import tag_roles
    vdi_ids = await tag_roles.marked_devices(db, "virtual_desktop", await tag_roles.ensure(db))
    extra = [cast(Device.device_type, String).label("device_type")]
    if vdi_ids is not None:   # grouped by only when Tag mapping marks virtual desktops (a constant can't be grouped by)
        extra.append(Device.id.in_(vdi_ids).label("vdi"))
    base = await pmx.base_conds(db, None, "infra", None, None)
    f = pf._folded("infra", base, extra)
    labels, cond_of = pf.labelled("infra", f, await signals.pentest_impacts(db))
    level = case(*[(cond_of("criticality", o), o) for o in pm.CRITICALITY], else_=None)
    vdi = f.c.vdi if vdi_ids is not None else false()
    q = select(literal(generation), f.c.vuln_id, *labels, level, f.c.device_type, vdi).distinct()
    cols = ["generation", "vuln_id", "exploitation", "exposure", "automatable", "impact", "criticality", "device_type", "vdi"]
    await db.execute(insert(IFR).from_select(cols, q))


async def refresh(db: AsyncSession) -> dict | None:
    """Write a new snapshot and swap readers to it. None when another run is going (single flight)."""
    from api.models.settings import AppSetting
    held = single_flight.acquire(LOCK, LOCK_TTL)
    if held is None:
        log.info("infrastructure facets: another refresh is running")
        return None
    try:
        was = await current(db)
        top = (await db.execute(select(func.max(IFR.generation)))).scalar()
        # taken inside the lock and above anything ever written (a run that died leaves rows), so never reused
        gen = max((was or {}).get("generation", 0), top or 0) + 1
        if (await db.connection()).dialect.name == "postgresql":   # one transaction: sorts and hashes in memory
            await db.execute(text("SET LOCAL work_mem = '256MB'"))
            await db.execute(text(f"SET LOCAL statement_timeout = '{BUILD_TIMEOUT_S}s'"))   # constant, not input
        await _build(db, gen)
        await db.commit()
        as_of = datetime.now(timezone.utc).isoformat(timespec="seconds")
        value = json.dumps({"generation": gen, "as_of": as_of})
        row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
        if row is None:
            db.add(AppSetting(key=KEY, value=value, is_sensitive=False))
        else:
            row.value = value
        # same transaction as the swap; the previous generation stays, so a reader that read the old pointer a moment
        # ago still finds its rows (it is dropped by the run after this one)
        keep = [gen] + ([was["generation"]] if was else [])
        await db.execute(delete(IFR).where(IFR.generation.notin_(keep)))
        await db.commit()
        log.info("infrastructure facets: generation %d as of %s", gen, as_of)
        return {"generation": gen, "as_of": as_of}
    finally:
        single_flight.release(held)
