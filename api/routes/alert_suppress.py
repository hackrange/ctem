"""Suppress or unsuppress Cyber Threats alerts for the whole team (cyber and admin). Each change is one audit entry
naming who, how many and which; the Suppressed view lists who suppressed each alert and when (api/core/threat_list.py)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.user import User

def _insert(db):
    from sqlalchemy.dialects.postgresql import insert as pg
    from sqlalchemy.dialects.sqlite import insert as lite
    return lite if db.bind.dialect.name == "sqlite" else pg


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)   # the timestamp columns are naive UTC


router = APIRouter(prefix="/api/v1/threat/alerts", tags=["threat"])
AlertKey = Annotated[str, StringConstraints(pattern=r"^threat_alert_[^#\s]{1,280}(#\d{1,4})?$", max_length=298)]   # #n: one of a list
MAX_IDS = 1000


class SuppressBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[AlertKey] = Field(min_length=1, max_length=MAX_IDS)
    suppressed: StrictBool
    reason: str | None = Field(None, max_length=300, pattern=r"^[^\x00-\x1f<>]*$")


class CloseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[AlertKey] = Field(min_length=1, max_length=MAX_IDS)
    closed: StrictBool
    classification: Literal["true_positive", "false_positive", "benign"] | None = None
    reason: str | None = Field(None, max_length=300, pattern=r"^[^\x00-\x1f<>]*$")


@router.post("/close")
async def close(body: CloseBody, me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    """Close or reopen alerts in CTEM. CrowdStrike alerts are refused: they close in CrowdStrike, so both stay in step."""
    import json

    from api.models.alert_suppress import AlertClose
    from api.models.settings import AppSetting
    from api.routes.admin import _audit
    ids = list(dict.fromkeys(body.ids))
    if body.closed:
        base = {i: i.split("#", 1)[0] for i in ids}
        rows = {r.key: r.value for r in (await db.execute(select(AppSetting).where(AppSetting.key.in_(set(base.values()))))).scalars()}
        if not rows:
            raise HTTPException(404, detail="Alert not found")

        def source(i):
            try:
                v = json.loads(rows[base[i]])
            except (KeyError, ValueError):
                return None
            n = i.partition("#")[2]
            v = v[int(n)] if isinstance(v, list) and n.isdigit() and int(n) < len(v) else v
            return v.get("source") if isinstance(v, dict) else None
        if any(source(i) == "crowdstrike" for i in ids if base[i] in rows):
            raise HTTPException(400, detail="Close CrowdStrike alerts in CrowdStrike, so both stay in step.")
        reason = " ".join((body.reason or "").split()) or None
        changed = []
        for i in (i for i in ids if base[i] in rows):
            stmt = _insert(db)(AlertClose.__table__).values(id=str(uuid.uuid4()), alert_key=i, classification=body.classification,
                                                            created_by=me.username, reason=reason, created_at=_now(), updated_at=_now())
            if (await db.execute(stmt.on_conflict_do_nothing(index_elements=["alert_key"]))).rowcount:
                changed.append(i)
        what = f"Closed in CTEM{f' as {body.classification}' if body.classification else ''}"
    else:
        changed = list((await db.execute(select(AlertClose.alert_key).where(AlertClose.alert_key.in_(ids)))).scalars())
        if changed:
            await db.execute(delete(AlertClose).where(AlertClose.alert_key.in_(changed)))
        what = "Reopened"
    if changed:
        names = ", ".join(i.removeprefix("threat_alert_")[:60] for i in changed[:3])
        await _audit(me, "threat.alert_close" if body.closed else "threat.alert_reopen", "alert", changed[0],
                     f"{what}: {len(changed)} alert(s){f' ({body.reason.strip()[:200]})' if body.closed and body.reason else ''}: "
                     f"{names}{' ...' if len(changed) > 3 else ''}"[:1000], db)
    await db.commit()
    return {"ok": True, "changed": len(changed)}


@router.post("/suppress")
async def suppress(body: SuppressBody, me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    from api.models.alert_suppress import AlertSuppress
    from api.models.settings import AppSetting
    from api.routes.admin import _audit
    ids = list(dict.fromkeys(body.ids))
    if body.suppressed:
        base = {i: i.split("#", 1)[0] for i in ids}
        known = set((await db.execute(select(AppSetting.key).where(AppSetting.key.in_(set(base.values()))))).scalars())
        if not known:
            raise HTTPException(404, detail="Alert not found")
        reason = " ".join((body.reason or "").split()) or None
        changed = []
        for i in (i for i in ids if base[i] in known):   # insert-or-skip, so two people at once never collide
            stmt = _insert(db)(AlertSuppress.__table__).values(id=str(uuid.uuid4()), alert_key=i, created_by=me.username,
                                                               reason=reason, created_at=_now(), updated_at=_now())
            if (await db.execute(stmt.on_conflict_do_nothing(index_elements=["alert_key"]))).rowcount:
                changed.append(i)
        what = "Suppressed for everyone"
    else:
        changed = list((await db.execute(select(AlertSuppress.alert_key).where(AlertSuppress.alert_key.in_(ids)))).scalars())
        if changed:
            await db.execute(delete(AlertSuppress).where(AlertSuppress.alert_key.in_(changed)))
        what = "Unsuppressed"
    if changed:
        names = ", ".join(i.removeprefix("threat_alert_")[:60] for i in changed[:3])
        await _audit(me, "threat.alert_suppress" if body.suppressed else "threat.alert_unsuppress", "alert", changed[0],
                     f"{what}: {len(changed)} alert(s){f' ({body.reason.strip()[:200]})' if body.suppressed and body.reason else ''}: "
                     f"{names}{' ...' if len(changed) > 3 else ''}"[:1000], db)
    await db.commit()
    return {"ok": True, "changed": len(changed)}
