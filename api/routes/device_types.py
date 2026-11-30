"""Integrations > Device types: how CTEM decided what each device is, and the scanner tags that mean "runs our agent"
(api/core/device_kind.py). Admins only; every change is in the Audit Log."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import device_kind
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/device-types", tags=["admin"])
log = logging.getLogger("open-ctem.device_types")
TagName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128, pattern=r"^[^\x00-\x1f<>]+$")]


class AgentTagsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_tags: list[TagName] = Field(max_length=50)


@router.get("")
async def get_device_types(admin: User = Depends(require("integrations.manage")), db: AsyncSession = Depends(get_session)):
    from api.models.device import Device, DeviceTag
    from api.models.tag import Tag
    owned = Device.device_type.notin_(device_kind.OWNED)
    rows = (await db.execute(select(Device.device_type, Device.type_confidence, Device.agent_capable, func.count())
                             .where(owned).group_by(Device.device_type, Device.type_confidence, Device.agent_capable))).all()
    summary = [{"device_type": t.value, "confidence": c, "agent_capable": a, "devices": n} for t, c, a, n in rows]
    summary.sort(key=lambda r: -r["devices"])
    # Tags on at least 10 devices, most used first: the picker's suggestions
    tags = (await db.execute(select(Tag.name, func.count(DeviceTag.device_id)).join(DeviceTag, DeviceTag.tag_id == Tag.id)
                             .group_by(Tag.name).having(func.count(DeviceTag.device_id) >= 10)
                             .order_by(func.count(DeviceTag.device_id).desc()).limit(300))).all()
    return {"agent_tags": await device_kind.agent_tags(db), "summary": summary,
            "tags": [{"name": n, "devices": c} for n, c in tags]}


@router.put("")
async def set_agent_tags(body: AgentTagsBody, admin: User = Depends(require("integrations.manage")),
                         db: AsyncSession = Depends(get_session)):
    from api.models.settings import AppSetting
    from api.routes.admin import _audit
    before = await device_kind.agent_tags(db)
    after = list(dict.fromkeys(body.agent_tags))
    row = (await db.execute(select(AppSetting).where(AppSetting.key == device_kind.AGENT_TAGS_KEY))).scalar_one_or_none()
    if row is None:
        db.add(AppSetting(key=device_kind.AGENT_TAGS_KEY, value=json.dumps(after), is_sensitive=False))
    else:
        row.value = json.dumps(after)
    await _audit(admin, "device_types.agent_tags", "setting", device_kind.AGENT_TAGS_KEY,
                 f"Agent tags: {', '.join(before) or 'none'} to {', '.join(after) or 'none'}"[:1000], db)
    await db.commit()
    if before != after:   # reclassify now and rescore what changed, one pipeline at a time
        from api.core.tasks import post_sync_pipeline
        try:
            post_sync_pipeline.delay(datetime.now(timezone.utc).isoformat())
        except Exception:  # noqa: BLE001 -- saved either way; the next sync reclassifies
            log.warning("device types: couldn't queue the reclassify run")
    return {"ok": True, "agent_tags": after}
