"""Rewrite MAC addresses stored before 1.33.5 in the one spelling every write now uses (api/core/device_match.py
normalize_mac). Hourly with the snapshots; only rows not already in that spelling are read, so after the first run
it touches nothing."""
from __future__ import annotations

from sqlalchemy import func, or_, select, update

from api.core.device_match import normalize_mac
from api.models.device import Device

BATCH = 2000


async def backfill(db) -> int:
    m = Device.mac_address
    odd = or_(m != func.lower(m), m.like("%-%"), m.like("%.%"), func.length(m) != 17)
    done = 0
    while True:
        rows = (await db.execute(select(Device.id, m).where(m.is_not(None), odd).limit(BATCH))).all()
        fix = [(i, normalize_mac(v)) for i, v in rows if normalize_mac(v) != v]
        for i, v in fix:
            await db.execute(update(Device).where(Device.id == i).values(mac_address=v).execution_options(synchronize_session=False))
        await db.commit()
        done += len(fix)
        if len(rows) < BATCH or not fix:   # what's left can't be spelled better (not 12 hex digits)
            return done
