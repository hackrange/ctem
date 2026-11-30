"""Tags CTEM keeps on devices to match the EDR coverage check: ctem:edr-in-scope on every device it counts (has EDR,
or can run it and doesn't) and ctem:edr-missing on its Missing EDR list. Same active window, curated rules and groups
as the check (api/grc/checks/endpoint.py), refreshed after every sync; other tags are never touched."""
from __future__ import annotations

import logging

from sqlalchemy import delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.edr_tags")
IN_SCOPE, MISSING = "ctem:edr-in-scope", "ctem:edr-missing"
SOURCE = "ctem"   # Tag.source for tags CTEM maintains
CHECK = "ctem_edr_coverage"


async def scope_ids(db: AsyncSession) -> tuple[set[str], set[str]]:
    """(devices the check counts, devices on its Missing EDR list), with its saved curated rules applied."""
    from api.core.device_kind import edr_group
    from api.grc.checks import REGISTRY
    from api.grc.checks.endpoint import _active
    from api.models.device import Device
    from api.rules.apply import active_rules, combine, scoped
    check = REGISTRY[CHECK]
    clause, rule_thresholds, _, problem = combine(await active_rules(db, CHECK))
    if problem:
        raise ValueError(problem)
    t = check.parse(rule_thresholds)
    group = edr_group()
    with scoped(clause):
        active = _active(t["active_days"])
        counted = or_(Device.edr_active.is_(True), group == "missing")
        rows = (await db.execute(select(Device.id, Device.edr_active.is_(True)).where(active, counted))).all()
    return {str(i) for i, _ in rows}, {str(i) for i, covered in rows if not covered}


async def _sync(db: AsyncSession, name: str, want: set[str]) -> tuple[int, int]:
    from api.core.device_tags import _upsert, tag_id
    from api.models.device import DeviceTag
    tid = await tag_id(db, name, SOURCE)
    have = {str(i) for i in (await db.execute(select(DeviceTag.device_id).where(DeviceTag.tag_id == tid))).scalars()}
    add, drop = sorted(want - have), sorted(have - want)
    for i in range(0, len(add), 1000):
        await db.execute(_upsert(db, DeviceTag).values([{"device_id": d, "tag_id": tid} for d in add[i:i + 1000]])
                         .on_conflict_do_nothing())
    for i in range(0, len(drop), 1000):
        await db.execute(delete(DeviceTag).where(DeviceTag.tag_id == tid, DeviceTag.device_id.in_(drop[i:i + 1000])))
    return len(add), len(drop)


async def run(db: AsyncSession) -> dict:
    counted, missing = await scope_ids(db)
    out = {IN_SCOPE: await _sync(db, IN_SCOPE, counted), MISSING: await _sync(db, MISSING, missing)}
    await db.commit()
    log.info("EDR scope tags: %d in scope, %d missing (added, removed: %s)", len(counted), len(missing), out)
    return {"in_scope": len(counted), "missing": len(missing)}
