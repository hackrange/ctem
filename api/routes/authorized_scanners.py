"""Admin > Risk model > Authorized scanners (api/core/authorized_scanners.py). Admin only (admin.settings), validated
strictly and audited."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import authorized_scanners as sc
from api.core.db import get_session
from api.models.settings import AuditLog
from api.models.user import User

router = APIRouter(prefix="/api/v1/admin/authorized-scanners", tags=["admin"])


class Scanner(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str | None = Field(default=None, max_length=50)
    host: str | None = Field(default=None, max_length=253)
    label: str = Field(max_length=60)
    kind: str = Field(default="scanner", max_length=16)


class Scanners(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scanners: list[Scanner] = Field(max_length=sc.MAX)


def _name(e: dict) -> str:
    return (f"{e['label']} ({', '.join(x for x in (e.get('host'), e.get('address')) if x)}; "
            f"{sc.KINDS.get(e.get('kind') or 'scanner', 'Vulnerability scanner')})")


@router.get("")
async def get_scanners(_: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    return {"scanners": await sc.load(db)}


@router.put("")
async def put_scanners(body: Scanners, admin: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    try:
        before, after = await sc.save(db, [s.model_dump() for s in body.scanners])
    except ValueError as e:
        raise HTTPException(422, detail=str(e)) from None
    if before != after:
        b, a = {_name(e) for e in before}, {_name(e) for e in after}
        db.add(AuditLog(actor_user_id=str(admin.id), actor_username=admin.username, action="authorized_scanners.updated",
                        resource_type="setting", resource_id=sc.KEY,
                        detail=f"Authorized scanners: added {', '.join(sorted(a - b)) or 'none'}; removed {', '.join(sorted(b - a)) or 'none'}"[:500]))
    await db.commit()
    return {"scanners": after}
