"""Investigate on an alert's page (cyber and admin): start the read-only Splunk searches and read the answer. Each start
is in the Audit Log, since it looks up what a person did; the answer is encrypted at rest (api/core/alert_investigation.py)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/threat/alerts", tags=["threat"])
_ID = r"^(threat_alert_[^#\s]{1,280}(#\d{1,4})?|hunt_watch:[0-9a-f]{16})$"   # an alert, or a Watch finding
MAX_RUNNING = 5   # investigations running at once, across everyone


class StartBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: Annotated[str, StringConstraints(pattern=_ID, max_length=298)]


@router.get("/investigate")
async def read(id: str = Query(..., pattern=_ID, max_length=298), _: User = Depends(require("threat.alerts")),
               db: AsyncSession = Depends(get_session)):
    from api.core import alert_investigation as store
    got = await store.load(db, id)
    if got and got.get("status") == "running" and not store.running(got):
        got = {"status": "error", "error": "The investigation didn't finish. Try again."}
    return got or {"status": "none"}


@router.post("/investigate")
async def start(body: StartBody, me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    from api.core import alert_investigation as store
    from api.core.tasks_triage import alert_investigate
    from api.models.settings import AppSetting
    from api.routes.admin import _audit
    item, _ = await store.stored_alert(db, body.id)
    if item is None:
        raise HTTPException(404, detail="Alert not found" if body.id.startswith("threat_alert_") else "That finding is no longer on the Watch.")
    have = await store.load(db, body.id)
    if store.running(have):
        return {"status": "running"}
    recent = datetime.now(timezone.utc).replace(tzinfo=None) - store.STALE_RUN
    busy = (await db.execute(select(func.count()).select_from(AppSetting).where(
        AppSetting.key.like(store.PREFIX + "%"), AppSetting.updated_at >= recent))).scalar_one()
    if busy >= MAX_RUNNING * 4:   # rough cap on starts in the last few minutes, across everyone
        raise HTTPException(429, detail="Several investigations are running. Try again in a few minutes.")
    await store.save(db, body.id, {"status": "running", "started": datetime.now(timezone.utc).isoformat(), "by": me.username})
    await _audit(me, "threat.alert_investigate", "alert", body.id,
                 f"Investigated {'Watch finding' if body.id.startswith('hunt_watch:') else 'alert'} {body.id.removeprefix('threat_alert_')[:120]} in Splunk", db)
    alert_investigate.delay(body.id)
    return {"status": "running"}
