"""Where each office is, learned from the reported positions of desktops already placed there with high confidence.
Hourly, after location inference; kept in app_settings for the device location panel (api/routes/device_location.py)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import select

from api.core import geo

KEY = "office_anchors"


async def recompute(db) -> int:
    from api.models.device import Device
    from api.models.settings import AppSetting
    rows = (await db.execute(select(Device.position, Device.loc_city, Device.loc_state)
                             .where(Device.position.is_not(None), Device.loc_confidence == "high",
                                    Device.loc_city.is_not(None)))).all()
    points: dict[tuple[str, str], list[tuple[float, float]]] = {}
    for pos, city, state in rows:
        if isinstance(pos, dict) and pos.get("fixed") is True:
            points.setdefault((city, state or ""), []).append((float(pos["lat"]), float(pos["lon"])))
    found = geo.anchors(points)
    value = json.dumps({"at": datetime.now(timezone.utc).isoformat(), "offices": found})
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    if row is None:
        db.add(AppSetting(key=KEY, value=value, is_sensitive=False))
    else:
        row.value = value
    await db.commit()
    return len(found)


async def load(db) -> list[dict]:
    from api.models.settings import AppSetting
    v = (await db.execute(select(AppSetting.value).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        return list(json.loads(v or "{}").get("offices") or [])
    except (ValueError, AttributeError):
        return []
