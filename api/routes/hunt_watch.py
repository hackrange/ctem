"""Close or reopen a Watch finding for the whole team (cyber and admin), with the same classifications as an alert.
Each change is one audit entry; the Watch hides a closed finding until it drops out and comes back (api/hunt/watch_actions.py)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/hunt/watch", tags=["hunt"])


class CloseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{16}$")]
    closed: StrictBool
    classification: Literal["true_positive", "false_positive", "benign"] | None = None
    reason: str | None = Field(None, max_length=300, pattern=r"^[^\x00-\x1f<>]*$")


@router.post("/close")
async def close(body: CloseBody, me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    from api.hunt import watch_actions as wa
    from api.models.alert_suppress import AlertClose
    from api.routes.admin import _audit
    found = await wa.issue(db, body.key)
    if found is None:
        raise HTTPException(404, detail="That finding is no longer on the Watch.")
    k = wa.PREFIX + body.key
    gone = (await db.execute(delete(AlertClose).where(AlertClose.alert_key == k))).rowcount
    reason = " ".join((body.reason or "").split()) or None
    title = str(found.get("title") or "")[:120]
    if body.closed:   # closing again (it came back) starts the clock again
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        db.add(AlertClose(id=str(uuid.uuid4()), alert_key=k, classification=body.classification, created_by=me.username,
                          reason=reason, created_at=now, updated_at=now))
        what = f"Closed Watch finding{f' as {body.classification}' if body.classification else ''}: {title}{f' ({reason[:200]})' if reason else ''}"
        await _audit(me, "hunt.watch_close", "hunt_watch", body.key, what[:1000], db)
    elif gone:
        await _audit(me, "hunt.watch_reopen", "hunt_watch", body.key, f"Reopened Watch finding: {title}", db)
    await db.commit()
    return {"ok": True, "closed": body.closed}
