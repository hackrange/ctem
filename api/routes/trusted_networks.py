"""Admin > Risk model > Trusted networks (api/core/trusted_networks.py). Admin only (admin.settings, like the rest of
the Risk model tab), validated strictly and audited."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import trusted_networks as tn
from api.core.db import get_session
from api.models.settings import AuditLog
from api.models.user import User

router = APIRouter(prefix="/api/v1/admin/trusted-networks", tags=["admin"])


class Networks(BaseModel):
    model_config = ConfigDict(extra="forbid")
    networks: list[str] = Field(max_length=tn.MAX)


@router.get("")
async def get_networks(_: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    return {"networks": [str(n) for n in await tn.load(db)]}


@router.put("")
async def put_networks(body: Networks, admin: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    if any(len(x) > 50 for x in body.networks):
        raise HTTPException(422, detail="An entry is too long.")
    try:
        before, after = await tn.save(db, body.networks)
    except ValueError as e:
        raise HTTPException(422, detail=str(e)) from None
    if before != after:
        added, removed = sorted(set(after) - set(before)), sorted(set(before) - set(after))
        db.add(AuditLog(actor_user_id=str(admin.id), actor_username=admin.username, action="trusted_networks.updated",
                        resource_type="setting", resource_id=tn.KEY,
                        detail=f"Trusted networks: added {', '.join(added) or 'none'}; removed {', '.join(removed) or 'none'}"[:500]))
    await db.commit()
    return {"networks": after}
