"""Admin > Risk model > Cloud account classification: admins rate a cloud account High, Medium or Low, and the
Priority Calculator's Cloud resources in it get that criticality (api/core/cloud_accounts.py) in the same
transaction. Admin only (admin.settings, the same permission as the rest of the Risk model tab), validated strictly and
audited without the account id in the clear."""
from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import cloud_accounts
from api.core.db import get_session
from api.models.settings import AuditLog
from api.models.user import User

router = APIRouter(prefix="/api/v1/admin/cloud-accounts", tags=["admin"])
log = logging.getLogger("open-ctem.cloud_accounts")


class Classify(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account: str = Field(min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f<>]+$")
    level: Literal["High", "Medium", "Low"] | None = None   # None clears it


async def _view(db: AsyncSession) -> dict:
    classes = await cloud_accounts.load(db)
    accounts = await cloud_accounts.known(db)
    for a in accounts:
        a["level"] = classes.get(a["key"])
    seen = {a["key"] for a in accounts}
    # a classification for an account no resource names any more stays visible (by its key), so it can be cleared
    accounts += [{"key": k, "account_id": None, "account": None, "provider": None, "resources": 0, "level": v}
                 for k, v in classes.items() if k not in seen]
    return {"accounts": accounts, "levels": list(cloud_accounts.LEVELS)}


@router.get("")
async def list_accounts(_: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    return await _view(db)


@router.put("")
async def classify(body: Classify, admin: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    from api.core import priority_refresh, single_flight
    try:
        before, after, key, acct = await cloud_accounts.save(db, body.account, body.level)
    except ValueError as e:
        raise HTTPException(422, detail=str(e)) from None
    if before == after:   # nothing changed (clearing an account that was never set): nothing to audit or redo
        await db.commit()
        return await _view(db)
    db.add(AuditLog(actor_user_id=str(admin.id), actor_username=admin.username, action="cloud_account.classified",
                    resource_type="setting", resource_id=cloud_accounts.KEY,
                    detail=f"Cloud account {cloud_accounts.masked(acct, key)}: {before or 'not set'} to {after or 'not set'}"))
    try:   # asked before the commit, so a refresh that read the old level goes round once more
        single_flight.request_rerun(priority_refresh.LOCK, priority_refresh.LOCK_TTL)
    except Exception:  # noqa: BLE001 -- the rows are already updated below; the daily run is the backstop
        log.warning("could not flag the priority inputs refresh to rerun")
    await db.commit()   # its resources already carry the new level (the same transaction)
    return await _view(db)
