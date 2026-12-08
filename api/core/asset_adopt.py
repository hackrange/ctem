"""A device someone added by hand in Asset Management joins the real one once a tool reports it: by name when the
names match (every sync does that already), and here by serial number when they don't (the laptop was imaged with
another name). Only a device no tool has ever reported is folded in, and only into the one device a tool reports
with that serial; when that device already has its own asset record nothing moves, and it's logged for people."""
from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.assets")

MANUAL_ONLY = ",manual,"


async def adopt(db: AsyncSession) -> dict:
    """Merge each hand-entered device into the reported device with its serial. Returns counts."""
    from api.maintenance.merge_devices import _merge_one
    from api.models.device import Device, DeviceAssignment
    from api.models.settings import AuditLog
    A = DeviceAssignment
    manual = (await db.execute(select(Device, A.serial_number).join(A, A.device_id == Device.id)
                               .where(Device.sources == MANUAL_ONLY, A.serial_number.is_not(None)))).all()
    out = {"adopted": 0, "taken": 0, "ambiguous": 0}
    if not manual:
        return out
    serials = sorted({sn for _, sn in manual})
    reported: dict[str, list] = {}
    for i in range(0, len(serials), 1000):
        rows = (await db.execute(select(Device).where(Device.serial_number.in_(serials[i:i + 1000]),
                                                      func.coalesce(Device.sources, "") != MANUAL_ONLY))).scalars()
        for d in rows:
            reported.setdefault(d.serial_number, []).append(d)
    for dup, sn in manual:
        found = reported.get(sn) or []
        if not found:
            continue
        if len(found) > 1:
            out["ambiguous"] += 1
            continue
        keep = found[0]
        if (await db.execute(select(A.id).where(A.device_id == keep.id))).first():
            out["taken"] += 1
            log.info("asset adopt: serial matches a device that already has its own asset record; left for people")
            continue
        name = dup.hostname
        await _merge_one(db, keep, dup)
        db.add(AuditLog(actor_username="system", action="asset.adopt", resource_type="device", resource_id=str(keep.id),
                        detail=f"hand-entered {name} joined {keep.hostname}: same serial number"))
        out["adopted"] += 1
    await db.commit()
    return out
