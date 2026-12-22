"""
GRC exceptions and compliance summary sub-router.
Kept separate from grc.py to stay under the 500-line limit.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/grc", tags=["grc"])


# ── Risk exceptions ───────────────────────────────────────────────────────────

@router.get("/exceptions")
async def list_exceptions(
    _: User = Depends(require("grc.view")),
    db: AsyncSession = Depends(get_session),
    include_expired: bool = False,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0, le=1_000_000),
):
    from api.models.risk import RiskException
    from sqlalchemy import func

    q = select(RiskException).where(RiskException.is_active.is_(True))
    if not include_expired:
        now = datetime.now(timezone.utc)
        q = q.where(
            (RiskException.is_permanent.is_(True))
            | (RiskException.expires_at > now)
        )
    q = q.order_by(RiskException.approved_at.desc())

    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset(offset).limit(limit))
    items = result.scalars().all()

    return {
        "exceptions": [
            {
                "id": str(e.id),
                "finding_id": str(e.finding_id) if e.finding_id else None,
                "cve_id": e.cve_id,
                "reason": e.reason,
                "approved_by": e.approved_by,
                "approved_at": e.approved_at.isoformat(),
                "expires_at": e.expires_at.isoformat() if e.expires_at else None,
                "is_permanent": e.is_permanent,
            }
            for e in items
        ],
        "total": total,
    }


def _audit(db, user: User, action: str, exc, detail: str) -> None:
    from api.models.settings import AuditLog
    db.add(AuditLog(actor_user_id=str(user.id), actor_username=user.username, action=action, resource_type="grc_exception",
                    resource_id=str(exc.id), detail=f"{exc.cve_id or exc.finding_id or 'exception'}: {detail}"[:300]))


@router.post("/exceptions")
async def create_exception(
    body: ExceptionRequest,
    current_user: User = Depends(require("grc.exceptions")),
    db: AsyncSession = Depends(get_session),
):
    from api.models.risk import RiskException

    if not body.reason or len(body.reason.strip()) < 10:
        raise HTTPException(400, detail="reason must be at least 10 characters")

    if not body.is_permanent and not body.expires_at:
        raise HTTPException(400, detail="expires_at is required unless is_permanent=true")

    # Validate finding FK if provided
    finding_uuid = None
    if body.finding_id:
        try:
            finding_uuid = str(uuid.UUID(body.finding_id))
        except ValueError:
            raise HTTPException(400, detail="invalid finding_id")
        from api.models.vuln import Finding
        f = await db.get(Finding, finding_uuid)
        if f is None:
            raise HTTPException(404)

    exc = RiskException(
        finding_id=finding_uuid,
        cve_id=(body.cve_id or "")[:32] or None,
        reason=body.reason.strip()[:1024],
        approved_by=current_user.username,
        approved_at=datetime.now(timezone.utc),
        expires_at=body.expires_at,
        is_permanent=body.is_permanent,
    )
    db.add(exc)
    await db.flush()
    _audit(db, current_user, "grc_exception.create", exc, "permanent" if exc.is_permanent else f"until {exc.expires_at:%Y-%m-%d}")
    await db.commit()
    return {"id": str(exc.id), "created": True}


@router.delete("/exceptions/{exception_id}")
async def revoke_exception(
    exception_id: str,
    current_user: User = Depends(require("grc.exceptions")),
    db: AsyncSession = Depends(get_session),
):
    from api.models.risk import RiskException

    try:
        eid = str(uuid.UUID(exception_id))
    except ValueError:
        raise HTTPException(404)

    exc = await db.get(RiskException, eid)
    if exc is None:
        raise HTTPException(404)

    exc.is_active = False
    _audit(db, current_user, "grc_exception.revoke", exc, "revoked")
    await db.commit()
    return {"revoked": True}


# ── Compliance summary ────────────────────────────────────────────────────────

@router.get("/compliance")
async def get_compliance(
    _: User = Depends(require("grc.view")),
    db: AsyncSession = Depends(get_session),
):
    """Per-framework compliance as FairTPRM reports it (requirements implemented / total)."""
    from api.models.grc import GrcFramework

    rows = (await db.execute(select(GrcFramework).where(GrcFramework.is_active == True)  # noqa: E712
                             .order_by(GrcFramework.code))).scalars().all()
    return {"frameworks": [{
        "slug": f.code, "name": f.name, "score": round(f.compliance_percentage or 0),
        "passed": f.implemented, "partial": f.partial, "total": f.total_requirements,
    } for f in rows], "source": "fairtprm" if rows else None}


# ── Pydantic schemas ──────────────────────────────────────────────────────────

class ExceptionRequest(BaseModel):
    finding_id: str | None = None
    cve_id: str | None = None
    reason: str
    expires_at: datetime | None = None
    is_permanent: bool = False
