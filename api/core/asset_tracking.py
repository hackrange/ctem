"""Carrier tracking for shipped assets: ask the carrier (read only, api/integrations/carriers.py) and keep its
answer on the record. A delivery is noted but the shipment stays open until someone confirms it was received."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.asset_tracking")
EVERY = timedelta(hours=2)    # how often one shipment is asked about
BATCH = 200                   # shipments per scheduled run, so a big backlog can't hammer a carrier


async def refresh_one(db: AsyncSession, a) -> str | None:
    """Update one shipped record from its carrier; returns a short error to show, or None. Caller commits."""
    from api.integrations.carriers import CarrierError, track
    a.carrier_checked_at = datetime.now(timezone.utc)
    if not a.carrier:
        return "No carrier on this shipment"
    try:
        got = await track(db, a.carrier, a.tracking_number)
    except CarrierError as e:
        return str(e)[:120]
    except Exception:  # noqa: BLE001 -- never let one shipment stop the rest
        log.exception("carrier tracking failed")
        return "The carrier could not be reached"
    if got is None:
        return "No integration is set up for this carrier"
    a.carrier_code, a.carrier_status = got.code, (got.description or None)
    a.carrier_eta = got.eta
    if got.code == "delivered":
        a.delivered_at = got.delivered_at or a.delivered_at or datetime.now(timezone.utc)
    return None


async def refresh_due(db: AsyncSession) -> int:
    """Shipments not asked about in EVERY, oldest first, for carriers that have an integration."""
    from api.integrations.carriers import configured
    from api.models.device import DeviceAssignment as A
    carriers = await configured(db)
    if not carriers:
        return 0
    cut = datetime.now(timezone.utc) - EVERY
    rows = (await db.execute(select(A).where(
        A.status == "shipped", A.tracking_number.isnot(None), A.carrier.in_(sorted(carriers)),
        or_(A.carrier_code.is_(None), A.carrier_code != "delivered"),
        or_(A.carrier_checked_at.is_(None), A.carrier_checked_at < cut))
        .order_by(A.carrier_checked_at.asc().nulls_first()).limit(BATCH))).scalars().all()
    for a in rows:
        await refresh_one(db, a)
        await db.commit()
    return len(rows)
