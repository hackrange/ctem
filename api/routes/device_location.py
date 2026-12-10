"""A device's reported position for the globe on its page: nearest town and office, worked out on the server from
data shipped with open-ctem. Only people with devices.location who may see the device; every look is audited."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import geo, office_anchors
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/devices", tags=["devices"])


def _age_hours(at: str | None) -> float | None:
    try:
        t = datetime.fromisoformat(str(at))
    except ValueError:
        return None
    return round((datetime.now(timezone.utc) - (t if t.tzinfo else t.replace(tzinfo=timezone.utc))).total_seconds() / 3600, 1)


@router.get("/{device_id}/location")
async def device_location(device_id: uuid.UUID, u: User = Depends(require("devices.location")),
                          db: AsyncSession = Depends(get_session)):
    from api.routes.admin import _audit
    from api.routes.devices import _visible_device
    d = await _visible_device(device_id, u, db)   # same 404 for absent and not allowed
    pos = d.position if isinstance(d.position, dict) else None
    out: dict = {"office": {"city": d.loc_city, "state": d.loc_state, "confidence": d.loc_confidence} if d.loc_city else None}
    if pos:
        lat, lon = float(pos["lat"]), float(pos["lon"])
        out["position"] = {"lat": lat, "lon": lon, "source": "Windows location service (Tanium)",
                           "at": pos.get("at"), "age_hours": _age_hours(pos.get("at")), "confidence": "high"}
        out["town"] = geo.nearest_town(lat, lon)
        out["nearest_office"] = geo.nearest_office(lat, lon, await office_anchors.load(db))
    elif d.public_ip:
        # No position: the address it last reached the internet from, an ISP's, so only a rough hint
        out["fallback"] = {"public_ip": d.public_ip, "source": "EDR public address", "confidence": "low"}
    await _audit(u, "device.location_view", "device", str(d.id), f"Viewed the reported location of {d.hostname or d.id}", db)
    return out
